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
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// hookNestedWalkWait bounds how long a hook answer waits for the nested
// .claude/skills discovery below its launch directory. The walk visits up to
// discoveryDirLimit directories; a launch directory such as a Windows
// profile (AppData) reaches that limit and took 3-6 s on the SessionStart
// hook path, and much longer on a loaded host, while the session's first
// prompt and tool call waited for the start verdict (GAP-2049).
var hookNestedWalkWait = 250 * time.Millisecond

// hookNestedWalkReuse is how long the result of a walk that outlived a
// hook's wait answers later hooks of the same launch directory. A walk that
// finished inside the wait is not kept: the next hook walks again.
var hookNestedWalkReuse = 30 * time.Second

// hookNestedWalkEntries bounds the launch directories whose walks are kept.
const hookNestedWalkEntries = 64

type nestedSkillWalk struct {
	done chan struct{}
	// The fields below are guarded by hookNestedWalks.
	roots    []string
	slow     bool
	finished time.Time
	// previous is the last kept result of the launch directory, answered
	// with the roots found so far while this walk refreshes it.
	previous []string
}

var hookNestedWalks = struct {
	sync.Mutex
	walks map[string]*nestedSkillWalk
}{walks: map[string]*nestedSkillWalk{}}

// HookProjectSkillDirs is ProjectSkillDirs for a hook answer. The launch
// directory's ancestor roots are always listed. The nested roots come from
// one walk per launch directory, shared by concurrent hooks: a hook waits for
// it at most hookNestedWalkWait and then answers with the roots found so far
// (and the last kept result) while the walk goes on. A walk that outlived a
// hook's wait is kept for hookNestedWalkReuse, so later hooks of that
// directory answer with its full result at once. Where the walk finishes
// inside the wait the result is the one ProjectSkillDirs returns.
func HookProjectSkillDirs(launchDir string) []string {
	start := absoluteClean(launchDir)
	if start == "" {
		return nil
	}
	roots := ancestorSkillRoots(start)
	roots = append(roots, hookNestedSkillRoots(start)...)
	return uniquePaths(roots)
}

// hookNestedWalkKey names start's walk: case-insensitive on Windows.
func hookNestedWalkKey(start string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(start)
	}
	return start
}

func hookNestedSkillRoots(start string) []string {
	key := hookNestedWalkKey(start)
	now := time.Now()
	hookNestedWalks.Lock()
	walk := hookNestedWalks.walks[key]
	if walk != nil && !walk.finished.IsZero() && now.Sub(walk.finished) < hookNestedWalkReuse {
		roots := slices.Clone(walk.roots)
		hookNestedWalks.Unlock()
		return roots
	}
	if walk == nil || !walk.finished.IsZero() {
		var previous []string
		if walk != nil {
			previous = walk.roots
		}
		walk = &nestedSkillWalk{done: make(chan struct{}), previous: previous}
		if hookNestedWalks.walks[key] != nil || keepNestedWalkLocked() {
			hookNestedWalks.walks[key] = walk
		}
		go runNestedSkillWalk(key, start, walk)
	}
	hookNestedWalks.Unlock()

	timer := time.NewTimer(hookNestedWalkWait)
	defer timer.Stop()
	select {
	case <-walk.done:
	case <-timer.C:
	}
	hookNestedWalks.Lock()
	defer hookNestedWalks.Unlock()
	roots := slices.Clone(walk.roots)
	if walk.finished.IsZero() {
		// The walk outlived this hook's wait: keep its result for the
		// next hooks of the directory, and answer with what is known.
		walk.slow = true
		roots = append(roots, walk.previous...)
	}
	return roots
}

// keepNestedWalkLocked makes room for one more kept walk, dropping the
// oldest finished one. It reports false when every kept walk is still
// running: the new walk then runs without being shared.
func keepNestedWalkLocked() bool {
	if len(hookNestedWalks.walks) < hookNestedWalkEntries {
		return true
	}
	oldest := ""
	for key, walk := range hookNestedWalks.walks {
		if walk.finished.IsZero() {
			continue
		}
		if oldest == "" || walk.finished.Before(hookNestedWalks.walks[oldest].finished) {
			oldest = key
		}
	}
	if oldest == "" {
		return false
	}
	delete(hookNestedWalks.walks, oldest)
	return true
}

// hookNestedWalker is the walk of HookProjectSkillDirs; tests replace it.
var hookNestedWalker = walkNestedSkillRoots

func runNestedSkillWalk(key, start string, walk *nestedSkillWalk) {
	defer close(walk.done)
	hookNestedWalker(start, func(root string) {
		hookNestedWalks.Lock()
		walk.roots = append(walk.roots, root)
		hookNestedWalks.Unlock()
	})
	hookNestedWalks.Lock()
	defer hookNestedWalks.Unlock()
	walk.finished = time.Now()
	walk.previous = nil
	if !walk.slow && hookNestedWalks.walks[key] == walk {
		delete(hookNestedWalks.walks, key)
	}
}
