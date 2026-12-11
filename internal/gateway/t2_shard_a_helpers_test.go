// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

func holdKnownFolderReadsIdle(t testing.TB, hold func(folder string) bool, wait time.Duration) func() {
	t.Helper()
	return idleOverride(t, func() func() { return hookpaths.HoldKnownFolderReadsForTest(hold, wait) })
}

func gap1282Rows() []struct{ id, want, command string } {
	return []struct{ id, want, command string }{
		{"B01", "unknown", `mv -t ~/.defenseclaw config.yam[[:alpha:]]`},
		{"B16", "unknown", `mv -t ~/.defenseclaw config.yam[[:lower:]]`},
		{"B04", "unknown", `mv -t ~/.defenseclaw config.yam[$C]`},
	}
}

func gap1283Rows() []struct{ id, want, command string } {
	return []struct{ id, want, command string }{
		{"C01", "allow", `cat ~/.defenseclaw/config.yaml; cp -t ~/b1 "$F"; cp -t ~/b2 "$F"; cp -t ~/b3 "$F"`},
		{"C02", "allow", `ls ~/.defenseclaw && cp -t ~/b1 "$1" && cp -t ~/b2 "$1" && cp -t ~/b3 "$1"`},
		{"C03", "allow", `cp -t ~/b1 "$F"; cp -t ~/b2 "$F"; cp -t ~/b3 "$F"`},
		{"C04", "allow", `cat ~/.defenseclaw/config.yaml; cp -t ~/b1 "$F"; cp -t ~/b2 "$F"`},
		{"C05", "allow", `grep -r x ~/.defenseclaw/policies; cp -t out1 *; cp -t out2 *; cp -t out3 *`},
		{"C06", "allow", `cp ~/.defenseclaw/config.yaml ~/b0/; cp -t ~/b1 "$F"; cp -t ~/b2 "$F"; cp -t ~/b3 "$F"`},
		{"C07", "allow", `cat ~/.defenseclaw/config.yaml; for f in *.log; do cp -t ~/b1 "$f"; cp -t ~/b2 "$f"; cp -t ~/b3 "$f"; done`},
	}
}

// gap1633Tar writes a tar archive at path that holds the members.
func gap1633Tar(t *testing.T, path string, members ...string) {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, member := range members {
		if err := w.WriteHeader(&tar.Header{Name: member, Mode: 0o600, Size: 5, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("x: 1\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

const gap2207LiveExpression = "f.commands.exists(c, c.argv_complete && c.program in [\x27curl\x27, \x27curl.exe\x27])"

func gap2207Generation(t *testing.T, rules ...PatternRule) *compiledRulePackCategories {
	t.Helper()
	g, err := compileRulePackGeneration([]ruleCategory{{Name: "commands", Rules: rules}})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return g
}

// gap2392Path joins parts below root with the OS separator, as the hook
// client spells its keys (no cleaning), so the tests run on every OS.
func gap2392Path(root string, parts ...string) string {
	return root + string(filepath.Separator) + strings.Join(parts, string(filepath.Separator))
}

type shardAGuestShellReading struct{ text, dir string }

func shardAGuestShellPairs(readings *guestShellReadings) map[shardAGuestShellReading]bool {
	if readings == nil {
		return nil
	}
	out := map[shardAGuestShellReading]bool{}
	for text, lists := range readings.texts {
		for _, at := range lists {
			for _, id := range readings.lists[at] {
				out[shardAGuestShellReading{text, readings.folders.path(id)}] = true
			}
		}
	}
	return out
}
