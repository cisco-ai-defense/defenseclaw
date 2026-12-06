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

package claudecodepath

import (
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// GAP-2099: a walk started before the first hook of a launch directory whose
// walk outlives the hook's wait (a home folder) gives that first hook the
// whole result, not what the hook's wait found.
func TestPrewarmHookProjectSkillDirsGivesTheFirstHookTheWholeResult(t *testing.T) {
	resetHookNestedWalks(t)
	hookNestedWalkWait = 20 * time.Millisecond
	pause := 3 * hookNestedWalkWait
	launch := t.TempDir()
	early := filepath.Join(launch, "a", ".claude", "skills")
	late := filepath.Join(launch, "z", ".claude", "skills")
	hookNestedWalker = func(start string, found func(string)) {
		found(early)
		time.Sleep(pause)
		found(late)
	}
	PrewarmHookProjectSkillDirs(launch)
	waitForKeptWalk(t, launch)
	first := HookProjectSkillDirs(launch)
	if !slices.Contains(first, early) || !slices.Contains(first, late) {
		t.Fatalf("first answer after the prewarm = %v, want both nested roots", first)
	}
}

// A prewarm walk that ends inside the hook's wait is not kept: the first hook
// walks again, as without the prewarm.
func TestPrewarmHookProjectSkillDirsKeepsNoFastWalk(t *testing.T) {
	resetHookNestedWalks(t)
	hookNestedWalkWait = 10 * time.Second
	done := make(chan struct{})
	hookNestedWalker = func(start string, found func(string)) { close(done) }
	launch := t.TempDir()
	PrewarmHookProjectSkillDirs(launch)
	<-done
	deadline := time.Now().Add(5 * time.Second)
	for {
		hookNestedWalks.Lock()
		kept := len(hookNestedWalks.walks)
		hookNestedWalks.Unlock()
		if kept == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("kept %d walks after a fast prewarm, want none", kept)
		}
		time.Sleep(time.Millisecond)
	}
}
