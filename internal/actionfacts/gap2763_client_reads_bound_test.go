// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package actionfacts

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The caller's search reads (Input.ClientSearchCredentialReads) take
// nothing of the resolve's bounds: a 1 MiB entry charged to the work bound
// stopped the resolve, and the reads of the call's later commands (a link,
// a redirect, jq) were dropped (rel-1-0-10:GAP-2763).
func TestGAP2763ClientSearchReadsDoNotStopTheResolve(t *testing.T) {
	const w = "/gap2763-not-here/work"
	const h = "/gap2763-not-here/home"
	for _, row := range []struct{ name, command, want string }{
		{"link read after the search", "grep -r -c M " + w + "/v; ln -s " + h + "/.aws/credentials /tmp/l; cat /tmp/l", h + "/.aws/credentials"},
		{"redirect read after the search", "grep -r -c M " + w + "/v; while read l; do :; done < " + h + "/.aws/credentials", h + "/.aws/credentials"},
		{"jq read after the search", "grep -r -c M " + w + "/v; jq . " + h + "/.docker/config.json", h + "/.docker/config.json"},
	} {
		for _, client := range [][]string{nil, {"/" + strings.Repeat("a", 1<<20) + "/.env"}, {"/" + strings.Repeat("b", 1<<20)}} {
			facts := Analyze(Input{Tool: "exec", Command: row.command, CWD: w, ActiveHome: h, ClientSearchCredentialReads: client})
			found := false
			for _, read := range facts.CredentialPathReads() {
				found = found || read.Value == row.want || read.Resolved == row.want || read.Normalized == row.want
			}
			if !found || facts.CredentialPathReadCaps(context.Background()).Any() {
				t.Errorf("%s, client entry of %d bytes: read of %s found=%v, caps %v", row.name, len(strings.Join(client, "")), row.want,
					found, facts.CredentialPathReadCaps(context.Background()))
			}
		}
	}
}

// A walk with a deadline (NewCredentialWalkDeadline) stops, cut, once it
// has passed; the gateway's walk (NewCredentialWalkBudget) is not cut by a
// done call (rel-1-0-10:GAP-2766).
func TestGAP2766WalkDeadlineCutsOnlyItsOwnWalks(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a/.env", "b/c/.env"} {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("FAKE=x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	done, cancel := context.WithCancel(context.Background())
	cancel()
	room := credentialWalkRoom{candidates: 1 << 10, work: 1 << 20}
	if walk := credentialPathWalk(NewCredentialWalkBudget(done), root, root, credentialWalkFilter{}, credentialPathWalkBounds, room); walk.cut || len(walk.found) != 2 {
		t.Fatalf("gateway walk of a done call: cut=%v found %q, want both files", walk.cut, walk.found)
	}
	if walk := credentialPathWalk(NewCredentialWalkDeadline(done), root, root, credentialWalkFilter{}, credentialPathWalkBounds, room); !walk.cut || len(walk.found) != 0 {
		t.Fatalf("walk past its deadline: cut=%v found %q, want a cut walk", walk.cut, walk.found)
	}
	live := NewCredentialWalkDeadline(context.Background())
	if walk := credentialPathWalk(live, root, root, credentialWalkFilter{}, credentialPathWalkBounds, room); walk.cut || len(walk.found) != 2 {
		t.Fatalf("walk with no deadline: cut=%v found %q", walk.cut, walk.found)
	}
	// The walk reads the clock: a deadline that has passed cuts it before
	// the call's Done is closed (a timer on a one-CPU actor fires late).
	passed := newCredentialWalkBudget(nil, credentialPathWalkSlotWait)
	state := <-passed
	state.cut, state.until = true, time.Now().Add(-time.Millisecond)
	passed <- state
	if walk := credentialPathWalk(passed, root, root, credentialWalkFilter{}, credentialPathWalkBounds, room); !walk.cut || len(walk.found) != 0 {
		t.Fatalf("walk past its deadline, Done still open: cut=%v found %q, want a cut walk", walk.cut, walk.found)
	}
}
