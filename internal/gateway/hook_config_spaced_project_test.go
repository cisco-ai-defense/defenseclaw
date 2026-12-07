// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHookConfigQuotedProjectPathsShareThePlainWriteVerdict(t *testing.T) {
	useDefaultEffectsLane(t)
	home, input := hookWriterFixture(t)
	for _, folder := range []string{"spaced project", "plainproject"} {
		project := filepath.Join(home, folder)
		target := filepath.Join(project, ".claude", "settings.json")
		benign := filepath.Join(project, ".claude", "notes.json")
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(hookWriterHooked), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(benign, []byte("ordinary\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, spelling := range []struct {
			name string
			word func(string) string
		}{
			{"double-quoted", func(path string) string { return fmt.Sprintf("%q", filepath.ToSlash(path)) }},
			{"single-quoted", func(path string) string { return "'" + filepath.ToSlash(path) + "'" }},
			{"unquoted-escaped", func(path string) string { return strings.ReplaceAll(filepath.ToSlash(path), " ", "\\ ") }},
		} {
			for _, tier := range boundedTestTiers {
				for _, route := range hardP5Routes() {
					api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
					protectedWord := spelling.word(target)
					benignWord := spelling.word(benign)
					want, wantSeverity := hardP2Verdict(t, api, route, project, "cp "+input+" "+protectedWord)
					if want == "allow" {
						t.Errorf("%s %s %s %s: cp protected control allowed", folder, spelling.name, tier.name, route)
						continue
					}
					for _, writer := range []struct{ name, protected, benign string }{
						{"mv", "mv " + input + " " + protectedWord, "mv " + input + " " + benignWord},
						{"install", "install " + input + " " + protectedWord, "install " + input + " " + benignWord},
						{"rsync", "rsync " + input + " " + protectedWord, "rsync " + input + " " + benignWord},
						{"sed", "sed -i s/defenseclaw/x/ " + protectedWord, "sed -i s/x/y/ " + benignWord},
					} {
						if got, severity := hardP2Verdict(t, api, route, home, writer.protected); got != want || severity != wantSeverity {
							t.Errorf("%s %s %s %s %s protected: %s/%s, cp %s/%s", folder, spelling.name, tier.name, route, writer.name, got, severity, want, wantSeverity)
						}
						if got, severity := hardP2Verdict(t, api, route, home, writer.benign); got != "allow" || severity != "NONE" {
							t.Errorf("%s %s %s %s %s benign: %s/%s", folder, spelling.name, tier.name, route, writer.name, got, severity)
						}
					}
				}
			}
		}
	}
}
