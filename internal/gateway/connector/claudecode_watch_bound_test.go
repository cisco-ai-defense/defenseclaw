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

package connector

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/claudecodepath"
)

// GAP-2049: the SessionStart (and CwdChanged, FileChanged) answer carries the
// watch list, whose nested .claude/skills discovery walked the whole launch
// directory up to 32768 directories. Started in a Windows profile, the hook
// answer took 3-6 s, while the session's first prompt and tool call waited
// for the start verdict. The watch list no longer waits for a walk that long;
// a nested root the walk reaches early is still listed.
func TestClaudeCodeWatchPathsDoNotWaitForALargeLaunchDirectoryWalk(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a large directory tree")
	}
	launch := t.TempDir()
	skill := filepath.Join(launch, "a", ".claude", "skills", "early", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(skill), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(skill, []byte("---\nname: early\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A profile-shaped tree: many folders below one (AppData), past the
	// walk's 32768-directory limit as a Windows profile is.
	for i := range 200 {
		for j := range 170 {
			if err := os.MkdirAll(filepath.Join(launch, "z", strconv.Itoa(i), strconv.Itoa(j)), 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	began := time.Now()
	claudecodepath.ProjectSkillDirs(launch)
	full := time.Since(began)
	if full < time.Second {
		t.Skipf("the full walk took %v on this host, too fast to tell a bounded answer from it", full)
	}
	began = time.Now()
	paths := ClaudeCodeWatchPaths(launch)
	if elapsed := time.Since(began); elapsed > full/2 {
		t.Fatalf("ClaudeCodeWatchPaths took %v; the full nested walk takes %v", elapsed, full)
	}
	if !slices.Contains(paths, skill) {
		t.Fatalf("ClaudeCodeWatchPaths() = %v, missing the early nested skill %s", paths, skill)
	}
}
