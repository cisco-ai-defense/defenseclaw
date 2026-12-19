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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop/latch"
)

// chainedEngageRelease engages and releases one chained cp-prod directive,
// leaving the cp-prod floor at 2 in state.json, receipt.json and history/.
func chainedEngageRelease(t *testing.T, store Store, clock func() time.Time) {
	t.Helper()
	if _, err := Apply(context.Background(), &Directive{
		Schema: DirectiveSchema, ID: "es-1", Issuer: "cp-prod", Seq: 1, PrevSeq: uint64Ptr(0),
		Action: ActionEngage, Mode: ModeDeny, Scope: Scope{All: true}, Reason: "incident",
	}, ApplyOptions{Store: store, Now: clock, RequireChainedSeq: true}); err != nil {
		t.Fatalf("engage: %v", err)
	}
	if _, err := Apply(context.Background(), &Directive{
		Schema: DirectiveSchema, ID: "es-rel-1", Issuer: "cp-prod", Seq: 2, PrevSeq: uint64Ptr(1),
		Action: ActionRelease, ReleaseIDs: []string{"es-1"},
	}, ApplyOptions{Store: store, Now: clock, RequireChainedSeq: true}); err != nil {
		t.Fatalf("release: %v", err)
	}
}

// A --reset-store that fails the anti-replay or chain check must not touch
// the invalid store: state.json and the latch stay where they are and the
// store keeps failing closed (INVALID), never DISENGAGED.
func TestResetStoreRejectedReplayOrChainGapLeavesInvalidStoreIntact(t *testing.T) {
	dir := t.TempDir()
	store := NewFileStore(FileStoreOptions{Layout: OSSLayout(dir)})
	now := time.Unix(1700000000, 0)
	clock := func() time.Time { return now }
	chainedEngageRelease(t, store, clock)

	corrupt := []byte("{corrupt")
	if err := os.WriteFile(store.Layout().StatePath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	// A latch ahead of every epoch makes the store doubly invalid.
	if err := store.WriteLatch(99, []latch.Entry{{ScopeKind: latch.ScopeAll}}); err != nil {
		t.Fatal(err)
	}
	latchBefore, err := os.ReadFile(store.Layout().LatchPath)
	if err != nil {
		t.Fatal(err)
	}

	assertIntact := func(what string) {
		t.Helper()
		raw, err := os.ReadFile(store.Layout().StatePath)
		if err != nil || !bytes.Equal(raw, corrupt) {
			t.Fatalf("%s: state.json was moved or rewritten: %q %v", what, raw, err)
		}
		gotLatch, err := os.ReadFile(store.Layout().LatchPath)
		if err != nil || !bytes.Equal(gotLatch, latchBefore) {
			t.Fatalf("%s: latch was moved or rewritten: %q %v", what, gotLatch, err)
		}
		if _, err := os.Stat(filepath.Join(store.Layout().StateDir, QuarantineDirName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: a rejected reset quarantined files: %v", what, err)
		}
		snap, status := LoadSnapshot(store, now)
		if !status.Invalid || snap == nil || !snap.Invalid {
			t.Fatalf("%s: store must stay fail-closed INVALID, got snap=%+v status=%+v", what, snap, status)
		}
		if d := snap.Evaluate(RequestContext{Surface: SurfaceHook, Connector: "codex"}, now); !d.Matched || !d.Invalid {
			t.Fatalf("%s: invalid store must still deny: %+v", what, d)
		}
	}

	// Replay: cp-prod seq 2 is at the recovered floor.
	_, err = Apply(context.Background(), &Directive{
		Schema: DirectiveSchema, ID: "es-reset-replay", Issuer: "cp-prod", Seq: 2, PrevSeq: uint64Ptr(1),
		Action: ActionRelease, Scope: Scope{All: true},
	}, ApplyOptions{Store: store, Now: clock, ResetStore: true, RequireChainedSeq: true})
	if !errors.Is(err, ErrReplay) {
		t.Fatalf("replayed reset: err = %v, want ErrReplay", err)
	}
	assertIntact("replayed reset")

	// Chain gap: prev_seq 4 does not follow the recovered floor 2.
	_, err = Apply(context.Background(), &Directive{
		Schema: DirectiveSchema, ID: "es-reset-gap", Issuer: "cp-prod", Seq: 5, PrevSeq: uint64Ptr(4),
		Action: ActionRelease, Scope: Scope{All: true},
	}, ApplyOptions{Store: store, Now: clock, ResetStore: true, RequireChainedSeq: true})
	if !errors.Is(err, ErrChainGap) {
		t.Fatalf("chain-gapped reset: err = %v, want ErrChainGap", err)
	}
	assertIntact("chain-gapped reset")

	// The next chained seq recovers the store.
	res, err := Apply(context.Background(), &Directive{
		Schema: DirectiveSchema, ID: "es-reset-ok", Issuer: "cp-prod", Seq: 3, PrevSeq: uint64Ptr(2),
		Action: ActionRelease, Scope: Scope{All: true},
	}, ApplyOptions{Store: store, Now: clock, ResetStore: true, RequireChainedSeq: true})
	if err != nil {
		t.Fatalf("valid reset: %v", err)
	}
	if len(res.Quarantined) != 2 {
		t.Fatalf("valid reset quarantined %v, want state.json and latch", res.Quarantined)
	}
	if res.Epoch <= 99 {
		t.Fatalf("reset epoch %d must exceed the highest known epoch 99", res.Epoch)
	}
	if snap, status := LoadSnapshot(store, now); status.Invalid || snap != nil {
		t.Fatalf("after a valid reset the store is disengaged: snap=%+v status=%+v", snap, status)
	}
}

// Invariant 3 in Apply: a latch at the epoch of a state with no stored
// directives is the tampered or uncleared latch LoadSnapshot fails closed
// on; Apply refuses it too until a reset-store.
func TestApplyRefusesLatchAtReleasedEpoch(t *testing.T) {
	dir := t.TempDir()
	store := NewFileStore(FileStoreOptions{Layout: OSSLayout(dir)})
	now := time.Unix(1700000000, 0)
	clock := func() time.Time { return now }
	st := NewEmptyState()
	st.Epoch = 3
	st.Floors[LocalAdminIssuer] = 3
	if _, err := store.WriteState(st); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteLatch(3, []latch.Entry{{ScopeKind: latch.ScopeAll}}); err != nil {
		t.Fatal(err)
	}
	if _, status := LoadSnapshot(store, now); !status.Invalid {
		t.Fatalf("LoadSnapshot must fail closed: %+v", status)
	}
	_, err := Apply(context.Background(), &Directive{
		Schema: DirectiveSchema, ID: "es-new", Issuer: LocalAdminIssuer, Seq: 4,
		Action: ActionEngage, Mode: ModeDeny, Scope: Scope{All: true}, Reason: "x",
	}, ApplyOptions{Store: store, Now: clock})
	if !errors.Is(err, ErrStateInvalid) || !strings.Contains(err.Error(), "no active directives") {
		t.Fatalf("engage over a latch at a released epoch: err = %v, want ErrStateInvalid", err)
	}
	res, err := Apply(context.Background(), &Directive{
		Schema: DirectiveSchema, ID: "es-reset", Issuer: LocalAdminIssuer, Seq: 4,
		Action: ActionRelease, Scope: Scope{All: true},
	}, ApplyOptions{Store: store, Now: clock, ResetStore: true})
	if err != nil || len(res.Quarantined) == 0 {
		t.Fatalf("reset-store: res=%+v err=%v", res, err)
	}
	if _, status := LoadSnapshot(store, now); status.Invalid {
		t.Fatalf("after reset-store: %+v", status)
	}
}

// The history entry is on disk before the gateway poke, so a live reload
// imports the engage and the release at once.
func TestApplyAppendsHistoryBeforeGatewayPoke(t *testing.T) {
	dir := t.TempDir()
	store := NewFileStore(FileStoreOptions{Layout: OSSLayout(dir)})
	for i, action := range []Action{ActionEngage, ActionRelease} {
		d := &Directive{
			Schema: DirectiveSchema, ID: fmt.Sprintf("es-h-%d", i), Issuer: LocalAdminIssuer, Seq: uint64(i + 1),
			Action: action, Scope: Scope{All: true},
		}
		if action == ActionEngage {
			d.Mode, d.Reason = ModeDeny, "x"
		}
		var sawEpoch uint64
		res, err := Apply(context.Background(), d, ApplyOptions{
			Store: store,
			PokeGateway: func(context.Context) error {
				hist, err := store.ReadHistoryAfter(0)
				if err != nil {
					return err
				}
				for _, h := range hist {
					if h.Directive.ID == d.ID {
						sawEpoch = h.Epoch
					}
				}
				return nil
			},
		})
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		if sawEpoch == 0 || sawEpoch != res.Epoch {
			t.Fatalf("%s: gateway poke saw history epoch %d, want %d", action, sawEpoch, res.Epoch)
		}
	}
}

// history/ stays bounded: the newest MaxHistoryEntries entries, plus the
// newest of every issuer, so a reset-store still recovers every floor.
func TestAppendHistoryPrunesBeyondRetentionKeepingEveryIssuer(t *testing.T) {
	dir := t.TempDir()
	store := NewFileStore(FileStoreOptions{Layout: OSSLayout(dir)})
	write := func(epoch uint64, issuer string, seq uint64) {
		t.Helper()
		if err := store.AppendHistory(HistoryEntry{
			Epoch: epoch,
			Directive: Directive{
				Schema: DirectiveSchema, ID: fmt.Sprintf("es-%d", epoch), Issuer: issuer, Seq: seq,
				Action: ActionEngage, Mode: ModeDeny, Scope: Scope{All: true}, Reason: "x",
			},
		}); err != nil {
			t.Fatal(err)
		}
	}
	write(1, "cp-old", 41)
	total := MaxHistoryEntries + 10
	for e := 2; e <= total; e++ {
		write(uint64(e), LocalAdminIssuer, uint64(e))
	}
	entries, err := os.ReadDir(store.Layout().HistoryDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != MaxHistoryEntries+1 {
		t.Fatalf("history holds %d entries, want %d (newest %d + cp-old's)", len(entries), MaxHistoryEntries+1, MaxHistoryEntries)
	}
	hist, err := store.ReadHistoryAfter(0)
	if err != nil {
		t.Fatal(err)
	}
	if hist[0].Directive.Issuer != "cp-old" || hist[len(hist)-1].Epoch != uint64(total) {
		t.Fatalf("pruned the wrong entries: first=%+v last epoch=%d", hist[0].Directive, hist[len(hist)-1].Epoch)
	}
	if floors := recoverFloors(store, nil); floors["cp-old"] != 41 || floors[LocalAdminIssuer] != uint64(total) {
		t.Fatalf("recovered floors after pruning = %v", floors)
	}
}

// A slow AfterStateCommitted fan-out (sandbox stop / process termination) must
// NOT hold the store lock, so a concurrent release --all succeeds immediately
// and its newer epoch receipt is never clobbered when the earlier fan-out ends.
func TestApplyReleasesLockBeforeAfterStateCommittedSoConcurrentReleaseSucceeds(t *testing.T) {
	dir := t.TempDir()
	store := NewFileStore(FileStoreOptions{Layout: OSSLayout(dir)})
	started := make(chan struct{})
	unblock := make(chan struct{})
	engageDone := make(chan error, 1)

	go func() {
		_, err := Apply(context.Background(), &Directive{
			Schema: DirectiveSchema, ID: "es-slow", Issuer: LocalAdminIssuer, Seq: 1,
			Action: ActionEngage, Mode: ModeTerminate, Scope: Scope{All: true}, Reason: "slow",
		}, ApplyOptions{
			Store: store,
			AfterStateCommitted: func(context.Context, *Snapshot, *ApplyResult) error {
				close(started)
				<-unblock
				return nil
			},
		})
		engageDone <- err
	}()

	<-started
	relCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	relRes, err := Apply(relCtx, &Directive{
		Schema: DirectiveSchema, ID: "es-rel-now", Issuer: LocalAdminIssuer, Seq: 2,
		Action: ActionRelease, Scope: Scope{All: true}, Reason: "abort",
	}, ApplyOptions{Store: store})
	if err != nil {
		close(unblock)
		t.Fatalf("concurrent release during AfterStateCommitted failed: %v", err)
	}
	if relRes.Epoch != 2 || relRes.ActiveCount != 0 {
		close(unblock)
		t.Fatalf("release result = %+v, want epoch 2 active 0", relRes)
	}

	close(unblock)
	if err := <-engageDone; err != nil {
		t.Fatalf("engage failed: %v", err)
	}
	rec, ok, err := store.ReadReceipt()
	if err != nil || !ok || rec.Epoch != 2 || rec.Action != ActionRelease {
		t.Fatalf("receipt after late engage finish = (%+v, %v, %v), want epoch 2 release", rec, ok, err)
	}
}

// Even if state.json is deleted outside --reset-store, Apply recovers issuer
// anti-replay floors from history so old sequences cannot be replayed.
func TestApplyMissingStateStillRecoversAntiReplayFloors(t *testing.T) {
	dir := t.TempDir()
	store := NewFileStore(FileStoreOptions{Layout: OSSLayout(dir)})
	if _, err := Apply(context.Background(), &Directive{
		Schema: DirectiveSchema, ID: "es-1", Issuer: "cp-1", Seq: 7,
		Action: ActionEngage, Mode: ModeDeny, Scope: Scope{All: true}, Reason: "x",
	}, ApplyOptions{Store: store}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(store.Layout().StatePath); err != nil {
		t.Fatal(err)
	}
	_ = store.RemoveLatch()
	_, err := Apply(context.Background(), &Directive{
		Schema: DirectiveSchema, ID: "es-replay", Issuer: "cp-1", Seq: 7,
		Action: ActionEngage, Mode: ModeDeny, Scope: Scope{All: true}, Reason: "replay",
	}, ApplyOptions{Store: store})
	if !errors.Is(err, ErrReplay) {
		t.Fatalf("replay after state.json removal: err = %v, want ErrReplay", err)
	}
}
