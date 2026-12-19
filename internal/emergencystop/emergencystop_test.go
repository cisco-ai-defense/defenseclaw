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
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop/latch"
)

func uint32Ptr(v uint32) *uint32 { return &v }
func uint64Ptr(v uint64) *uint64 { return &v }

func TestDecodeDirectiveStrictJSON(t *testing.T) {
	valid := `{
	  "schema": "emergency-stop-directive-v1",
	  "id": "es-01J123",
	  "issuer": "local-admin",
	  "seq": 1,
	  "action": "engage",
	  "mode": "halt",
	  "scope": {"connectors": ["claude-code"], "users": [{"uid": 1001}]},
	  "reason": "INC-100"
	}`
	d, err := DecodeDirective([]byte(valid))
	if err != nil {
		t.Fatalf("DecodeDirective valid: %v", err)
	}
	if d.Scope.Connectors[0] != "claudecode" {
		t.Fatalf("expected canonical claudecode, got %q", d.Scope.Connectors[0])
	}
	if len(d.Surfaces) != 1 || d.Surfaces[0] != SurfaceAll {
		t.Fatalf("expected default surfaces [*], got %v", d.Surfaces)
	}

	cases := map[string]string{
		"unknown field":     `{"schema":"emergency-stop-directive-v1","id":"es-1","issuer":"local-admin","seq":1,"action":"engage","scope":{"all":true},"reason":"x","extra":1}`,
		"duplicate key":     `{"schema":"emergency-stop-directive-v1","id":"es-1","id":"es-2","issuer":"local-admin","seq":1,"action":"engage","scope":{"all":true},"reason":"x"}`,
		"uppercase key":     `{"Schema":"emergency-stop-directive-v1","id":"es-1","issuer":"local-admin","seq":1,"action":"engage","scope":{"all":true},"reason":"x"}`,
		"utf8 bom":          "\xef\xbb\xbf" + valid,
		"trailing tokens":   valid + `{"a":1}`,
		"empty scope":       `{"schema":"emergency-stop-directive-v1","id":"es-1","issuer":"local-admin","seq":1,"action":"engage","scope":{},"reason":"x"}`,
		"all plus narrow":   `{"schema":"emergency-stop-directive-v1","id":"es-1","issuer":"local-admin","seq":1,"action":"engage","scope":{"all":true,"connectors":["codex"]},"reason":"x"}`,
		"bad user selector": `{"schema":"emergency-stop-directive-v1","id":"es-1","issuer":"local-admin","seq":1,"action":"engage","scope":{"users":[{"uid":1001,"name":"alice"}]},"reason":"x"}`,
		"oversized":         `{"schema":"emergency-stop-directive-v1","id":"es-1","issuer":"local-admin","seq":1,"action":"engage","scope":{"all":true},"reason":"` + strings.Repeat("x", MaxDirectiveBytes) + `"}`,
		"ttl too large":     `{"schema":"emergency-stop-directive-v1","id":"es-1","issuer":"local-admin","seq":1,"action":"engage","scope":{"all":true},"ttl_seconds":9999999,"reason":"x"}`,
		"release ambiguous": `{"schema":"emergency-stop-directive-v1","id":"es-1","issuer":"local-admin","seq":1,"action":"release","release_ids":["es-0"],"scope":{"all":true}}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeDirective([]byte(raw)); err == nil {
				t.Fatalf("expected DecodeDirective to reject %s", name)
			}
		})
	}
}

func TestSnapshotEvaluateFullScopeMatrix(t *testing.T) {
	now := time.Unix(1700000000, 0)
	st := &State{
		Schema: StateSchema,
		Epoch:  5,
		Floors: map[string]uint64{"local-admin": 5},
		ActiveDirectives: []ActiveDirective{
			{
				Directive: Directive{
					Schema:   DirectiveSchema,
					ID:       "es-conn-user",
					Issuer:   "local-admin",
					Seq:      1,
					Action:   ActionEngage,
					Mode:     ModeDeny,
					Scope:    Scope{Connectors: []string{"claudecode"}, Users: []UserSelector{{UID: uint32Ptr(1001)}, {Name: "alice"}, {SID: "S-1-5-21-100"}}},
					Surfaces: []string{SurfaceHook, SurfaceProxy},
					Reason:   "scoped deny",
				},
				ExpiresAtUnix: now.Add(time.Hour).Unix(),
			},
			{
				Directive: Directive{
					Schema:   DirectiveSchema,
					ID:       "es-tool-halt",
					Issuer:   "local-admin",
					Seq:      2,
					Action:   ActionEngage,
					Mode:     ModeHalt,
					Scope:    Scope{Tools: []string{"Bash"}, MCPServers: []string{"bad-mcp"}},
					Surfaces: []string{SurfaceAll},
					Reason:   "tool+mcp halt",
				},
			},
			{
				Directive: Directive{
					Schema:   DirectiveSchema,
					ID:       "es-group-prof",
					Issuer:   "local-admin",
					Seq:      3,
					Action:   ActionEngage,
					Mode:     ModeContain,
					Scope:    Scope{Groups: []string{"contractors"}, Profiles: []string{"restricted"}},
					Surfaces: []string{SurfaceAll},
					Reason:   "group+profile contain",
				},
			},
		},
	}
	snap := CompileSnapshot(st)

	// AND across dimensions: claudecode + uid 1001 matches on hook, not on acp.
	if d := snap.Evaluate(RequestContext{Surface: SurfaceHook, Connector: "claudecode", UID: uint32Ptr(1001)}, now); !d.Matched || d.Mode != ModeDeny || d.DirectiveID != "es-conn-user" {
		t.Fatalf("expected es-conn-user match, got %+v", d)
	}
	if d := snap.Evaluate(RequestContext{Surface: SurfaceACP, Connector: "claudecode", UID: uint32Ptr(1001)}, now); d.Matched {
		t.Fatalf("unexpected match on non-targeted surface acp: %+v", d)
	}
	// Wrong user does not match.
	if d := snap.Evaluate(RequestContext{Surface: SurfaceHook, Connector: "claudecode", UID: uint32Ptr(2002)}, now); d.Matched {
		t.Fatalf("wrong UID must not match: %+v", d)
	}
	// Unverified proxy caller fails closed on user-scoped stop.
	if d := snap.Evaluate(RequestContext{Surface: SurfaceProxy, Connector: "claudecode", UnverifiedUser: true}, now); !d.Matched {
		t.Fatal("unverified proxy caller must match user-scoped stop")
	}
	// Windows DOMAIN\alice and SID matching.
	if d := snap.Evaluate(RequestContext{Surface: SurfaceHook, Connector: "claudecode", Username: `CORP\Alice`}, now); !d.Matched {
		t.Fatal("DOMAIN\\Alice must match username alice")
	}
	if d := snap.Evaluate(RequestContext{Surface: SurfaceHook, Connector: "claudecode", SID: "s-1-5-21-100"}, now); !d.Matched {
		t.Fatal("case-insensitive SID must match")
	}
	// Unparsed tool call fails closed on tool/mcp scope.
	if d := snap.Evaluate(RequestContext{Surface: SurfaceHook, Connector: "codex", ToolCallUnparsed: true}, now); !d.Matched || d.Mode != ModeHalt {
		t.Fatalf("ToolCallUnparsed must match tool+mcp directive with halt: %+v", d)
	}
	// Strictest mode wins when multiple directives match.
	d := snap.Evaluate(RequestContext{
		Surface: SurfaceHook, Connector: "claudecode", UID: uint32Ptr(1001),
		Tools: []string{"bash"}, MCPServers: []string{"bad-mcp"},
	}, now)
	if !d.Matched || d.Mode != ModeHalt || len(d.DirectiveIDs) != 2 {
		t.Fatalf("expected strictest mode halt with 2 directive IDs, got %+v", d)
	}
	// Unresolved group/profile fails closed.
	if d := snap.Evaluate(RequestContext{Surface: SurfaceHook, GroupsUnresolved: true, ProfileUnresolved: true}, now); !d.Matched || d.Mode != ModeContain {
		t.Fatalf("unresolved group+profile must fail closed: %+v", d)
	}
	// Lazy TTL expiry: after 2h, es-conn-user expires.
	if d := snap.Evaluate(RequestContext{Surface: SurfaceHook, Connector: "claudecode", UID: uint32Ptr(1001)}, now.Add(2*time.Hour)); d.Matched {
		t.Fatalf("expired directive must not match: %+v", d)
	}

	// Narrowest zero-PII latch entries: es-conn-user publishes connectors:claudecode (no username/UID!);
	// es-tool-halt and es-group-prof have no connector restriction -> scoped.
	entries := snap.LatchEntries(now)
	if len(entries) != 3 {
		t.Fatalf("expected 3 latch entries, got %+v", entries)
	}
	if entries[0].ScopeKind != latch.ScopeConnectors || len(entries[0].Connectors) != 1 || entries[0].Connectors[0] != "claudecode" {
		t.Fatalf("expected narrowest PII-free connector latch entry, got %+v", entries[0])
	}
	rawLatch, err := latch.Render(snap.Epoch, entries)
	if err != nil {
		t.Fatalf("Render latch: %v", err)
	}
	if strings.Contains(string(rawLatch), "alice") || strings.Contains(string(rawLatch), "1001") || strings.Contains(string(rawLatch), "contractors") {
		t.Fatalf("PII leaked into public latch: %s", string(rawLatch))
	}
}

func TestApplyWriteOrderReplayChainAndRecovery(t *testing.T) {
	dir := t.TempDir()
	store := NewFileStore(FileStoreOptions{Layout: OSSLayout(dir)})
	now := time.Unix(1700000000, 0)
	clock := func() time.Time { return now }

	// Engage directive 1.
	var releasePokeSawHigherStateEpoch bool
	res, err := Apply(context.Background(), &Directive{
		Schema:  DirectiveSchema,
		ID:      "es-1",
		Issuer:  "cp-prod",
		Seq:     1,
		PrevSeq: uint64Ptr(0),
		Action:  ActionEngage,
		Mode:    ModeDeny,
		Scope:   Scope{All: true},
		Reason:  "incident",
	}, ApplyOptions{
		Store:             store,
		Actor:             "cli:admin",
		Now:               clock,
		RequireChainedSeq: true,
	})
	if err != nil {
		t.Fatalf("Apply engage: %v", err)
	}
	if res.Epoch != 1 || res.ActiveCount != 1 {
		t.Fatalf("unexpected engage result: %+v", res)
	}

	// Replay rejected.
	_, err = Apply(context.Background(), &Directive{
		Schema: DirectiveSchema, ID: "es-dup", Issuer: "cp-prod", Seq: 1, PrevSeq: uint64Ptr(0),
		Action: ActionEngage, Scope: Scope{All: true}, Reason: "replay",
	}, ApplyOptions{Store: store, Now: clock, RequireChainedSeq: true})
	if !errors.Is(err, ErrReplay) {
		t.Fatalf("expected ErrReplay, got %v", err)
	}

	// Chain gap rejected.
	_, err = Apply(context.Background(), &Directive{
		Schema: DirectiveSchema, ID: "es-gap", Issuer: "cp-prod", Seq: 5, PrevSeq: uint64Ptr(4),
		Action: ActionEngage, Scope: Scope{All: true}, Reason: "gap",
	}, ApplyOptions{Store: store, Now: clock, RequireChainedSeq: true})
	if !errors.Is(err, ErrChainGap) {
		t.Fatalf("expected ErrChainGap, got %v", err)
	}

	// Release: gateway poke MUST run BEFORE latch removal while state.epoch > latch.epoch!
	relRes, err := Apply(context.Background(), &Directive{
		Schema: DirectiveSchema, ID: "es-rel-1", Issuer: "cp-prod", Seq: 2, PrevSeq: uint64Ptr(1),
		Action: ActionRelease, ReleaseIDs: []string{"es-1"},
	}, ApplyOptions{
		Store:             store,
		Actor:             "cli:admin",
		Now:               clock,
		RequireChainedSeq: true,
		PokeGateway: func(context.Context) error {
			snap, st := LoadSnapshot(store, now)
			if st.Invalid || snap != nil {
				t.Errorf("mid-release gateway LoadSnapshot must be valid disengaged, got snap=%+v status=%+v", snap, st)
			}
			if st.StateEpoch == 2 && st.LatchExisted && st.LatchEpoch == 1 {
				releasePokeSawHigherStateEpoch = true
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Apply release: %v", err)
	}
	if !releasePokeSawHigherStateEpoch {
		t.Fatal("release PokeGateway did not observe state.epoch(2) > latch.epoch(1) before latch removal")
	}
	if relRes.Epoch != 2 || relRes.ActiveCount != 0 {
		t.Fatalf("unexpected release result: %+v", relRes)
	}
	if _, existed, err := store.ReadLatch(); err != nil || existed {
		t.Fatalf("latch must be removed after release, existed=%v err=%v", existed, err)
	}

	// Simulate corrupt state.json -> LoadSnapshot fails closed (Invalid) -> reset-store recovers while keeping floors!
	if err := os.WriteFile(store.Layout().StatePath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	invSnap, invStatus := LoadSnapshot(store, now)
	if !invStatus.Invalid || invSnap == nil || !invSnap.Invalid {
		t.Fatalf("corrupt state.json must return invalid snapshot: snap=%+v status=%+v", invSnap, invStatus)
	}
	if d := invSnap.Evaluate(RequestContext{Surface: SurfaceHook, Connector: "codex"}, now); !d.Matched || !d.Invalid {
		t.Fatalf("invalid snapshot must fail closed globally: %+v", d)
	}
	// Normal engage fails while invalid.
	if _, err := Apply(context.Background(), &Directive{
		Schema: DirectiveSchema, ID: "es-3", Issuer: "local-admin", Seq: 1,
		Action: ActionEngage, Scope: Scope{All: true}, Reason: "blocked by invalid",
	}, ApplyOptions{Store: store, Now: clock}); !errors.Is(err, ErrStateInvalid) {
		t.Fatalf("expected ErrStateInvalid, got %v", err)
	}
	// Reset-store recovers and preserves cp-prod floor (2)!
	recRes, err := Apply(context.Background(), &Directive{
		Schema: DirectiveSchema, ID: "es-reset", Issuer: "local-admin", Seq: 1,
		Action: ActionRelease, Scope: Scope{All: true},
	}, ApplyOptions{Store: store, Now: clock, ResetStore: true})
	if err != nil {
		t.Fatalf("reset-store failed: %v", err)
	}
	if len(recRes.Quarantined) == 0 {
		t.Fatal("expected corrupt state to be quarantined")
	}
	stAfter, _, err := store.LoadState()
	if err != nil {
		t.Fatalf("LoadState after reset: %v", err)
	}
	if stAfter.Floors["cp-prod"] < 2 {
		t.Fatalf("expected cp-prod floor >= 2 to be preserved across reset-store, got %+v", stAfter.Floors)
	}
}

func TestCrashRecoveryInvariants(t *testing.T) {
	dir := t.TempDir()
	store := NewFileStore(FileStoreOptions{Layout: OSSLayout(dir)})
	now := time.Unix(1700000000, 0)

	// Case A: crash after writing state.json on engage, before latch was written -> Repair rebuilds latch.
	st := &State{
		Schema: StateSchema, Epoch: 3, Floors: map[string]uint64{"local-admin": 1},
		ActiveDirectives: []ActiveDirective{{
			Directive: Directive{Schema: DirectiveSchema, ID: "es-a", Issuer: "local-admin", Seq: 1, Action: ActionEngage, Mode: ModeDeny, Scope: Scope{All: true}, Surfaces: []string{SurfaceAll}, Reason: "crash"},
		}},
	}
	if _, err := store.WriteState(st); err != nil {
		t.Fatal(err)
	}
	snap, status := LoadSnapshot(store, now)
	if status.Invalid || snap == nil || !status.NeedsLatchRepair {
		t.Fatalf("missing latch with active state must still enforce and flag repair: snap=%+v status=%+v", snap, status)
	}
	repaired, _, err := Repair(context.Background(), store, now)
	if err != nil || !repaired {
		t.Fatalf("Repair rebuild latch: repaired=%v err=%v", repaired, err)
	}
	if doc, existed, err := store.ReadLatch(); err != nil || !existed || doc.Epoch != 3 {
		t.Fatalf("expected repaired latch epoch 3, got doc=%+v existed=%v err=%v", doc, existed, err)
	}

	// Case B: latch ahead of state.json -> fail closed Invalid!
	if err := store.WriteLatch(9, []latch.Entry{{ScopeKind: latch.ScopeAll}}); err != nil {
		t.Fatal(err)
	}
	invSnap, invStatus := LoadSnapshot(store, now)
	if !invStatus.Invalid || !invSnap.Invalid {
		t.Fatalf("latch.epoch > state.epoch must fail closed: snap=%+v status=%+v", invSnap, invStatus)
	}
}

func TestConcurrentApplyAndEvaluateRace(t *testing.T) {
	dir := t.TempDir()
	store := NewFileStore(FileStoreOptions{Layout: OSSLayout(dir)})
	var ptr atomic.Pointer[Snapshot]

	var wg sync.WaitGroup
	stop := make(chan struct{})
	// Concurrent hot-path readers.
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = ptr.Load().Evaluate(RequestContext{Surface: SurfaceHook, Connector: "claudecode", UID: uint32Ptr(1001)}, time.Now())
				}
			}
		}()
	}

	for i := uint64(1); i <= 10; i++ {
		res, err := Apply(context.Background(), &Directive{
			Schema: DirectiveSchema,
			ID:     fmt.Sprintf("es-r-%d", i),
			Issuer: LocalAdminIssuer,
			Seq:    i*2 - 1,
			Action: ActionEngage,
			Mode:   ModeDeny,
			Scope:  Scope{Connectors: []string{"claudecode"}},
			Reason: "race",
		}, ApplyOptions{
			Store: store,
			PokeGateway: func(context.Context) error {
				snap, _ := LoadSnapshot(store, time.Now())
				ptr.Store(snap)
				return nil
			},
		})
		if err != nil {
			t.Fatalf("engage %d: %v", i, err)
		}
		ptr.Store(res.Snapshot)

		rel, err := Apply(context.Background(), &Directive{
			Schema: DirectiveSchema,
			ID:     fmt.Sprintf("es-rel-%d", i),
			Issuer: LocalAdminIssuer,
			Seq:    i * 2,
			Action: ActionRelease,
			Scope:  Scope{All: true},
		}, ApplyOptions{
			Store: store,
			PokeGateway: func(context.Context) error {
				snap, _ := LoadSnapshot(store, time.Now())
				ptr.Store(snap)
				return nil
			},
		})
		if err != nil {
			t.Fatalf("release %d: %v", i, err)
		}
		ptr.Store(rel.Snapshot)
	}
	close(stop)
	wg.Wait()
}

func BenchmarkEmergencyStopGateDisengaged(b *testing.B) {
	var snap *Snapshot
	req := RequestContext{Surface: SurfaceHook, Connector: "claudecode", UID: uint32Ptr(1001)}
	now := time.Now()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if d := snap.Evaluate(req, now); d.Matched {
			b.Fatal("unexpected match")
		}
	}
}

func TestMatchesUserADPrincipalAndUPN(t *testing.T) {
	now := time.Date(2026, 12, 19, 4, 0, 0, 0, time.UTC)
	st := NewEmptyState()
	st.Epoch = 1
	st.ActiveDirectives = []ActiveDirective{{
		Directive: Directive{
			Schema:   DirectiveSchema,
			ID:       "es-ad-upn",
			Issuer:   LocalAdminIssuer,
			Seq:      1,
			Action:   ActionEngage,
			Mode:     ModeDeny,
			Scope:    Scope{Users: []UserSelector{{Name: "dcad-r102-eng1@dclab.test"}}},
			Surfaces: []string{SurfaceAll},
			Reason:   "incident-42",
		},
	}}
	snap := CompileSnapshot(st)
	// Verified AD user whose UserName is bare but Principal/UPN carries @domain.
	if dec := snap.Evaluate(RequestContext{
		Surface:   SurfaceHook,
		Connector: "claudecode",
		Username:  "dcad-r102-eng1",
		Principal: "dcad-r102-eng1@dclab.test",
		UPN:       "dcad-r102-eng1@dclab.test",
	}, now); !dec.Matched {
		t.Fatalf("expected UPN selector to match verified Principal/UPN: %+v", dec)
	}
	// Different AD user in same domain must not match.
	if dec := snap.Evaluate(RequestContext{
		Surface:   SurfaceHook,
		Connector: "claudecode",
		Username:  "dcad-r102-eng2",
		Principal: "dcad-r102-eng2@dclab.test",
		UPN:       "dcad-r102-eng2@dclab.test",
	}, now); dec.Matched {
		t.Fatalf("other AD user unexpectedly matched: %+v", dec)
	}
	// Same bare name in a different domain must not match.
	if dec := snap.Evaluate(RequestContext{
		Surface:   SurfaceHook,
		Connector: "claudecode",
		Username:  "dcad-r102-eng1",
		Principal: "dcad-r102-eng1@other.test",
		UPN:       "dcad-r102-eng1@other.test",
	}, now); dec.Matched {
		t.Fatalf("different-domain user unexpectedly matched: %+v", dec)
	}
	// Verified user with only bare username (no domain) still matches when no UID/SID pinned.
	if dec := snap.Evaluate(RequestContext{
		Surface:   SurfaceHook,
		Connector: "claudecode",
		Username:  "dcad-r102-eng1",
	}, now); !dec.Matched {
		t.Fatalf("bare verified username without domain should not fail open: %+v", dec)
	}
}

func TestPruneExpiredRemovesExpiredDirectivesAndLatch(t *testing.T) {
	dir := t.TempDir()
	store := NewFileStore(FileStoreOptions{Layout: OSSLayout(dir)})
	base := time.Date(2026, 12, 19, 4, 0, 0, 0, time.UTC)

	if _, err := Apply(context.Background(), &Directive{
		Schema:     DirectiveSchema,
		ID:         "es-ttl-1",
		Issuer:     LocalAdminIssuer,
		Seq:        1,
		Action:     ActionEngage,
		Mode:       ModeDeny,
		Scope:      Scope{All: true},
		TTLSeconds: 60,
		Reason:     "cert-ttl",
	}, ApplyOptions{Store: store, Now: func() time.Time { return base }}); err != nil {
		t.Fatalf("Apply engage: %v", err)
	}
	if _, existed, err := store.ReadLatch(); err != nil || !existed {
		t.Fatalf("expected latch before expiry, existed=%v err=%v", existed, err)
	}

	// Before expiry: no-op.
	expired, _, err := PruneExpired(context.Background(), store, base.Add(30*time.Second))
	if err != nil || len(expired) != 0 {
		t.Fatalf("PruneExpired before expiry = %v, %v; want empty", expired, err)
	}

	// After expiry: directive pruned, epoch advanced, latch removed.
	expired, epoch, err := PruneExpired(context.Background(), store, base.Add(65*time.Second))
	if err != nil || len(expired) != 1 || expired[0].Directive.ID != "es-ttl-1" || epoch != 2 {
		t.Fatalf("PruneExpired after expiry = len=%d epoch=%d err=%v", len(expired), epoch, err)
	}
	if _, existed, err := store.ReadLatch(); err != nil || existed {
		t.Fatalf("expected expired latch removed, existed=%v err=%v", existed, err)
	}
	st, existed, err := store.LoadState()
	if err != nil || !existed || len(st.ActiveDirectives) != 0 {
		t.Fatalf("expected empty active directives after prune, existed=%v active=%d err=%v", existed, len(st.ActiveDirectives), err)
	}
}
