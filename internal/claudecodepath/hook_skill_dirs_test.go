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
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func resetHookNestedWalks(t *testing.T) {
	t.Helper()
	wait, walker := hookNestedWalkWait, hookNestedWalker
	reset := func() {
		hookNestedWalks.Lock()
		hookNestedWalks.walks = map[string]*nestedSkillWalk{}
		hookNestedWalks.Unlock()
	}
	reset()
	t.Cleanup(func() {
		hookNestedWalkWait, hookNestedWalker = wait, walker
		reset()
	})
}

// GAP-2049: a launch directory whose nested walk is slow (a Windows profile
// reaches the walk's directory limit) must not hold the hook answer. The hook
// answers inside its wait with the ancestor roots and the nested roots found
// so far; the walk goes on and later hooks answer with its full result at once.
func TestHookProjectSkillDirsAnswersInsideTheWaitWhileTheWalkGoesOn(t *testing.T) {
	resetHookNestedWalks(t)
	hookNestedWalkWait = 50 * time.Millisecond
	launch := t.TempDir()
	early := filepath.Join(launch, "a", ".claude", "skills")
	late := filepath.Join(launch, "z", ".claude", "skills")
	release := make(chan struct{})
	var walks atomic.Int32
	hookNestedWalker = func(start string, found func(string)) {
		walks.Add(1)
		found(early)
		<-release
		found(late)
	}
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})

	began := time.Now()
	first := HookProjectSkillDirs(launch)
	if elapsed := time.Since(began); elapsed > 5*time.Second {
		t.Fatalf("HookProjectSkillDirs waited %v for a walk that does not end", elapsed)
	}
	if !slices.Contains(first, filepath.Join(launch, ".claude", "skills")) || !slices.Contains(first, early) {
		t.Fatalf("first answer = %v, want the launch root and %s", first, early)
	}
	if slices.Contains(first, late) {
		t.Fatalf("first answer = %v lists a root the walk has not reached", first)
	}

	close(release)
	waitForKeptWalk(t, launch)
	// The next hook answers with the kept result at once and refreshes it
	// with a new walk, which does not hold the answer.
	block := make(chan struct{})
	defer close(block)
	refreshing := make(chan struct{}, 1)
	hookNestedWalker = func(start string, found func(string)) {
		walks.Add(1)
		refreshing <- struct{}{}
		<-block
	}
	began = time.Now()
	second := HookProjectSkillDirs(launch)
	if elapsed := time.Since(began); elapsed >= hookNestedWalkWait {
		t.Fatalf("an answer with a kept result waited %v for its refresh", elapsed)
	}
	if !slices.Contains(second, early) || !slices.Contains(second, late) {
		t.Fatalf("second answer = %v, want both nested roots of the kept walk", second)
	}
	select {
	case <-refreshing:
	case <-time.After(5 * time.Second):
		t.Fatal("the kept result was not refreshed by a walk")
	}
	if got := walks.Load(); got != 2 {
		t.Fatalf("walks = %d, want the kept result refreshed by one walk", got)
	}
	// A hook while the refresh runs shares it and answers the kept result.
	third := HookProjectSkillDirs(launch)
	if !slices.Contains(third, early) || !slices.Contains(third, late) {
		t.Fatalf("answer during the refresh = %v, want the last result", third)
	}
	if got := walks.Load(); got != 2 {
		t.Fatalf("walks = %d, want the running refresh shared", got)
	}
}

// GAP-2101: after a slow walk, a nested skill root made later is listed once
// a later hook's refresh walk reaches it, not only after a fixed reuse time.
func TestHookProjectSkillDirsListsARootMadeAfterASlowWalk(t *testing.T) {
	resetHookNestedWalks(t)
	hookNestedWalkWait = 20 * time.Millisecond
	launch := t.TempDir()
	old := filepath.Join(launch, "a", ".claude", "skills")
	made := filepath.Join(launch, "b", ".claude", "skills")
	var madeYet atomic.Bool
	release := make(chan struct{})
	var once atomic.Bool
	pause := 2 * hookNestedWalkWait
	hookNestedWalker = func(start string, found func(string)) {
		found(old)
		if once.CompareAndSwap(false, true) {
			<-release // the first walk outlives the hook's wait
		} else {
			time.Sleep(pause) // so are the refreshes
		}
		if madeYet.Load() {
			found(made)
		}
	}
	if first := HookProjectSkillDirs(launch); slices.Contains(first, made) {
		t.Fatalf("first answer = %v lists a root not made yet", first)
	}
	close(release)
	waitForKeptWalk(t, launch)
	madeYet.Store(true)
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := HookProjectSkillDirs(launch)
		if slices.Contains(got, made) {
			if !slices.Contains(got, old) {
				t.Fatalf("answer = %v dropped %s", got, old)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("answers never list %s made after the slow walk: %v", made, got)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// GAP-2100: when every kept walk is still running, a hook of another launch
// directory starts no walk of its own: at most hookNestedWalkEntries walks run.
func TestHookProjectSkillDirsStartsNoWalkPastTheKeptLimit(t *testing.T) {
	resetHookNestedWalks(t)
	hookNestedWalkWait = time.Millisecond
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	var walks atomic.Int32
	hookNestedWalker = func(start string, found func(string)) {
		walks.Add(1)
		<-release
	}
	base := t.TempDir()
	for i := range hookNestedWalkEntries + 8 {
		launch := filepath.Join(base, fmt.Sprint(i))
		got := HookProjectSkillDirs(launch)
		if !slices.Contains(got, filepath.Join(launch, ".claude", "skills")) {
			t.Fatalf("answer for %s = %v, want its launch root", launch, got)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for walks.Load() < hookNestedWalkEntries && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	if got := walks.Load(); got != hookNestedWalkEntries {
		t.Fatalf("walks = %d with every kept walk running, want %d", got, hookNestedWalkEntries)
	}
}

func waitForKeptWalk(t *testing.T, launch string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		hookNestedWalks.Lock()
		walk := hookNestedWalks.walks[launchKey(launch)]
		finished := walk != nil && !walk.finished.IsZero()
		hookNestedWalks.Unlock()
		if finished {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the slow walk was not kept for the next hooks")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A walk that ends inside the wait answers exactly as ProjectSkillDirs and is
// not kept: a nested root created later is listed by the next hook, as on rel.
func TestHookProjectSkillDirsOnAFastTreeMatchesProjectSkillDirs(t *testing.T) {
	resetHookNestedWalks(t)
	hookNestedWalkWait = 10 * time.Second
	repository := filepath.Join(t.TempDir(), "repo")
	launch := filepath.Join(repository, "apps", "web")
	nested := filepath.Join(launch, "packages", "ui", ".claude", "skills")
	for _, dir := range []string{filepath.Join(repository, ".git"), nested} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := HookProjectSkillDirs(launch), ProjectSkillDirs(launch); !slices.Equal(got, want) {
		t.Fatalf("HookProjectSkillDirs() = %v, want %v", got, want)
	}
	added := filepath.Join(launch, "packages", "api", ".claude", "skills")
	if err := os.MkdirAll(added, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := HookProjectSkillDirs(launch); !slices.Contains(got, added) {
		t.Fatalf("HookProjectSkillDirs() = %v, missing the new nested root %s", got, added)
	}
	hookNestedWalks.Lock()
	kept := len(hookNestedWalks.walks)
	hookNestedWalks.Unlock()
	if kept != 0 {
		t.Fatalf("kept %d fast walks, want none", kept)
	}
}

// Concurrent hooks of one launch directory share one walk.
func TestHookProjectSkillDirsSharesOneWalk(t *testing.T) {
	resetHookNestedWalks(t)
	hookNestedWalkWait = 20 * time.Millisecond
	launch := t.TempDir()
	release := make(chan struct{})
	defer close(release)
	var walks atomic.Int32
	hookNestedWalker = func(start string, found func(string)) {
		walks.Add(1)
		<-release
	}
	done := make(chan struct{})
	for range 8 {
		go func() {
			HookProjectSkillDirs(launch)
			done <- struct{}{}
		}()
	}
	for range 8 {
		<-done
	}
	if got := walks.Load(); got != 1 {
		t.Fatalf("walks = %d, want one shared walk", got)
	}
}

func launchKey(launch string) string {
	return hookNestedWalkKey(absoluteClean(launch))
}
