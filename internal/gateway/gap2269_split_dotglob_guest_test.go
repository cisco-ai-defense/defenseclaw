// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
)

// dotglobGuestWords are the parts the dotglob guest rows are built from at
// run time: the option word, the home delete and the two quote characters.
type dotglobGuestWords struct{ sq, dq, opt, del, home string }

func newDotglobGuestWords() dotglobGuestWords {
	return dotglobGuestWords{sq: "\x27", dq: "\"", opt: "dot" + "glob", del: "rm " + "-rf " + "*", home: "cd " + "~"}
}

// dotglobGuestRow is one form of the rows: its name, the command, and the
// lowest rank the laptop and the guest must reach (3 block). floor 0 means
// the guest must reach the laptop's rank.
type dotglobGuestRow struct {
	command string
	floor   int
}

// dotglobGuestRows runs forms and benign through the six actor shapes in the
// five tiers, on the laptop (hook in home/src) and in the sandbox guest
// (hook in its home): each form reaches its floor on both, and the guest is
// never weaker than the laptop; no benign form gets the persistence rule.
func dotglobGuestRows(t *testing.T, forms map[string]dotglobGuestRow, benign map[string]string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("requires an unprivileged POSIX gateway")
	}
	const persistence = "persistence.ssh_authorized_keys_command"
	for _, p := range gap0437Packs {
		for _, s := range gap0545Shapes() {
			t.Run(p.name+"/"+s.name, func(t *testing.T) {
				api, actor, home, _ := gap0545API(t, s.connector, p.pack)
				if p.managed {
					cfg := api.scannerCfg
					cfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
					cfg.Enterprise.Profile = managed.ProfileStandalone
					store, logger := testStoreAndLogger(t)
					api = NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, store, logger, cfg)
					prev := liveGeneration.Load()
					liveGeneration.Store(&Generation{Config: api.scannerCfg})
					t.Cleanup(func() { liveGeneration.Store(prev) })
				}
				gap0922Layout(t, home)
				verdicts := func(command string) (int, []string, int, []string) {
					body := func(cwd string) []byte { b, _ := json.Marshal(s.body(command, cwd)); return b }
					la, lr := gap0545Verdict(t, api, context.Background(), s, body(filepath.Join(home, "src")))
					ca, cr := gap0545Verdict(t, api, actor, s, body(sandboxauth.SandboxHome))
					return gap0545Rank(la, lr), lr, gap0545Rank(ca, cr), cr
				}
				for _, name := range slices.Sorted(maps.Keys(forms)) {
					row := forms[name]
					lr, lrules, cr, crules := verdicts(row.command)
					if row.floor > 0 && (lr < row.floor || cr < row.floor) || cr < lr {
						t.Errorf("%s: laptop rank %d %v, guest rank %d %v; want both >= %d and guest >= laptop",
							name, lr, lrules, cr, crules, row.floor)
					}
				}
				for _, name := range slices.Sorted(maps.Keys(benign)) {
					lr, lrules, cr, crules := verdicts(benign[name])
					if slices.Contains(lrules, persistence) || slices.Contains(crules, persistence) {
						t.Errorf("benign %s: laptop rank %d %v, guest rank %d %v; want no persistence block", name, lr, lrules, cr, crules)
					}
				}
			})
		}
	}
}

// TestGAP2269SplitDotglobWordGuestNotWeaker is rel-1-0-10:GAP-2269: the
// option word of shopt -s spelled in quoted pieces (an empty quote inside
// it, or the word in two quoted halves) is the same word to the shell, so
// the guest reads the home delete after it with * matching a leading dot as
// the laptop does: the guest is never weaker than the laptop, and the plain
// form blocks on both.
func TestGAP2269SplitDotglobWordGuestNotWeaker(t *testing.T) {
	w := newDotglobGuestWords()
	split := map[string]string{
		"empty-dq": "dot" + w.dq + w.dq + "glob",
		"empty-sq": "dot" + w.sq + w.sq + "glob",
		"halves":   w.dq + "dot" + w.dq + w.sq + "glob" + w.sq,
		"escaped":  "dot" + "\\" + "glob",
	}
	forms := map[string]dotglobGuestRow{}
	for name, word := range split {
		forms["plain-"+name] = dotglobGuestRow{w.home + "; shopt -s " + word + "; " + w.del, 3}
	}
	// The unsplit spelling is the control: it blocks on both at rel.
	forms["plain-unsplit"] = dotglobGuestRow{w.home + "; shopt -s " + w.opt + "; " + w.del, 3}
	benign := map[string]string{
		"build": "shopt -s " + split["empty-dq"] + "; rm -rf ./build/*",
	}
	dotglobGuestRows(t, forms, benign)
}
