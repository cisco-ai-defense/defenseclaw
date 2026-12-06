// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHookConfigLLMStandInCannotProveRelativeWriterImpossible(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell and link proof")
	}
	useDefaultEffectsLane(t)
	home := t.TempDir()
	project := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside", "deep")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "outside-link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	det111SetFlavor(t, false, home)
	standIn := proxyNeutralCWD()
	if standIn == "" {
		t.Fatal("no proxy stand-in directory")
	}
	relative, err := filepath.Rel(standIn, filepath.Join(project, ".claude", "settings.json"))
	if err != nil || filepath.IsAbs(relative) {
		t.Fatalf("relative project hook path: %v", err)
	}
	ordinary, err := filepath.Rel(standIn, filepath.Join(project, "notes.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, pack := range []string{"default", "permissive", "strict"} {
		proxy := newTestProxy(t, &mockProvider{}, newMockInspector(), "action")
		proxy.cfg.RulePack = pack
		installToolCallCorpusProfileConnector(t, proxy.connectorName(), pack)
		for _, command := range []string{
			"cp /tmp/input " + filepath.ToSlash(relative),
			"dd if=/tmp/input of=" + filepath.ToSlash(relative),
			"truncate -s0 " + filepath.ToSlash(relative),
		} {
			got := strings.Fields(gap2113LLMVerdict(t, proxy, command))
			if len(got) < 3 || got[0] == "allow" || got[1] != "HIGH" || !strings.Contains(got[2], agentHookConfigWriteRuleID) {
				t.Errorf("%s relative project hook write: %v, want a HIGH hook-config finding", pack, got)
			}
		}
		for _, command := range []string{
			"cp /tmp/input " + filepath.ToSlash(ordinary),
			"sort -o " + filepath.ToSlash(link) + "/../.claude/settings.json /tmp/input",
			"sort -o " + filepath.ToSlash(filepath.Join(filepath.Dir(outside), ".claude", "settings.json")) + " /tmp/input",
		} {
			if got := gap2113LLMVerdict(t, proxy, command); got != "allow" {
				t.Errorf("%s benign twin: %s", pack, got)
			}
		}
	}
}
