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

// hookNestedWalkEntries bounds the launch directories whose walks are kept,
// and so the walks that run at once: every walk is one of them.
const hookNestedWalkEntries = 64

type nestedSkillWalk struct {
	done chan struct{}
	// walker and wait are read when the walk is made, so the walk needs no
	// lock to read them.
	walker func(start string, found func(string))
	wait   time.Duration
	// The fields below are guarded by hookNestedWalks.
	roots []string
	// slow marks a walk that outlived a hook's wait or ran longer than
	// hookNestedWalkWait: its result is kept when it finishes.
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
// one walk per launch directory, shared by concurrent hooks.
//
// Where no result of the directory is kept, a hook waits for the walk at most
// hookNestedWalkWait and then answers with the roots found so far while the
// walk goes on. A walk that finishes inside the wait gives the result
// ProjectSkillDirs returns and is not kept: the next hook walks again.
//
// A slow walk's result is kept. The next hook of the directory answers with
// it at once, plus what a new walk finds, and starts that walk: a nested root
// made after the kept walk is listed once the new walk reaches it, not after
// a fixed reuse time (GAP-2101).
//
// At most hookNestedWalkEntries walks are kept or running. When every one of
// them is still running, a hook of another directory starts no walk and
// answers with the ancestor roots only, so walks never pile up (GAP-2100).
func HookProjectSkillDirs(launchDir string) []string {
	start := absoluteClean(launchDir)
	if start == "" {
		return nil
	}
	roots := ancestorSkillRoots(start)
	roots = append(roots, hookNestedSkillRoots(start)...)
	return uniquePaths(roots)
}

// PrewarmHookProjectSkillDirs starts the nested walk of launchDir without
// waiting for it. A walk that outlives a hook's wait (a home folder) then
// has its result kept before the first hook of that directory, so the first
// watch list of a session started there is the whole one, not what the hook's
// wait found (GAP-2099). It does nothing when a walk of the directory is kept
// or running, or when no walk can be kept.
func PrewarmHookProjectSkillDirs(launchDir string) {
	start := absoluteClean(launchDir)
	if start == "" {
		return
	}
	key := hookNestedWalkKey(start)
	hookNestedWalks.Lock()
	defer hookNestedWalks.Unlock()
	if hookNestedWalks.walks[key] != nil || !keepNestedWalkLocked() {
		return
	}
	walk := newNestedSkillWalk(nil)
	hookNestedWalks.walks[key] = walk
	go runNestedSkillWalk(key, start, walk)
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
	hookNestedWalks.Lock()
	walk := hookNestedWalks.walks[key]
	switch {
	case walk != nil && !walk.finished.IsZero():
		// A kept result: refresh it with a new walk.
		walk = newNestedSkillWalk(walk.roots)
		hookNestedWalks.walks[key] = walk
		go runNestedSkillWalk(key, start, walk)
	case walk == nil:
		if !keepNestedWalkLocked() {
			hookNestedWalks.Unlock()
			return nil
		}
		walk = newNestedSkillWalk(nil)
		hookNestedWalks.walks[key] = walk
		go runNestedSkillWalk(key, start, walk)
	}
	// With a kept result to answer, the hook does not wait for its refresh.
	wait := walk.previous == nil
	hookNestedWalks.Unlock()

	if wait {
		timer := time.NewTimer(walk.wait)
		select {
		case <-walk.done:
		case <-timer.C:
		}
		timer.Stop()
	}
	hookNestedWalks.Lock()
	defer hookNestedWalks.Unlock()
	roots := slices.Clone(walk.roots)
	if walk.finished.IsZero() {
		// The walk is still running: answer with what is known. One that
		// outlived this hook's wait is slow: its result is kept for the
		// next hooks of the directory.
		walk.slow = walk.slow || wait
		roots = append(roots, walk.previous...)
	}
	return roots
}

// keepNestedWalkLocked makes room for one more walk, dropping the oldest
// finished one. It reports false when every kept walk is still running.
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

func newNestedSkillWalk(previous []string) *nestedSkillWalk {
	return &nestedSkillWalk{
		done:     make(chan struct{}),
		walker:   hookNestedWalker,
		wait:     hookNestedWalkWait,
		previous: previous,
	}
}

func runNestedSkillWalk(key, start string, walk *nestedSkillWalk) {
	defer close(walk.done)
	began := time.Now()
	walk.walker(start, func(root string) {
		hookNestedWalks.Lock()
		walk.roots = append(walk.roots, root)
		hookNestedWalks.Unlock()
	})
	took := time.Since(began)
	hookNestedWalks.Lock()
	defer hookNestedWalks.Unlock()
	walk.finished = time.Now()
	walk.previous = nil
	walk.slow = walk.slow || took > walk.wait
	if !walk.slow && hookNestedWalks.walks[key] == walk {
		delete(hookNestedWalks.walks, key)
	}
}
