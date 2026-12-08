// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestShellProfileDDOutputThroughLinkedParentMatchesDirect(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell path")
	}
	useDefaultEffectsLane(t)
	root := t.TempDir()
	home := filepath.Join(root, "outer", "account")
	if err := os.MkdirAll(filepath.Join(home, "project"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "project-link")
	if err := os.Symlink(filepath.Join(home, "project"), link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, tier := range boundedTestTiers {
		for _, route := range hardP5Routes() {
			api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
			for _, name := range []string{".bashrc", "notes.txt"} {
				plain := "dd if=/tmp/input of=" + filepath.ToSlash(filepath.Join(home, name))
				linked := "dd if=/tmp/input of=" + filepath.ToSlash(link) + "/../" + name
				want, severity := hardP2Verdict(t, api, route, home, plain)
				got, gotSeverity := hardP2Verdict(t, api, route, home, linked)
				if got != want || gotSeverity != severity {
					t.Errorf("%s %s %s linked %s/%s, direct %s/%s", tier.name, route, name, got, gotSeverity, want, severity)
				}
			}
		}
	}
	// Model tool calls have no caller CWD; the absolute linked output still
	// reaches the same file when the proxy places the command locally.
	det111SetFlavor(t, false, home)
	for _, pack := range []string{"default", "permissive", "strict"} {
		proxy := newTestProxy(t, &mockProvider{}, newMockInspector(), "action")
		proxy.cfg.RulePack = pack
		installToolCallCorpusProfileConnector(t, proxy.connectorName(), pack)
		for _, name := range []string{".bashrc", "notes.txt"} {
			plain := "dd if=/tmp/input of=" + filepath.ToSlash(filepath.Join(home, name))
			linked := "dd if=/tmp/input of=" + filepath.ToSlash(link) + "/../" + name
			want := gap2113LLMVerdict(t, proxy, plain)
			if got := gap2113LLMVerdict(t, proxy, linked); got != want {
				t.Errorf("llm %s %s linked %s, direct %s", pack, name, got, want)
			}
		}
	}
}
