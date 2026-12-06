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

//go:build !windows

package manager

import (
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/sandboxfeed"
)

// tetragon-pr GAP-0113: an idle sandbox recorded its running supervisor
// (python3, pid 95, source tetragon) ending, and one sample later starting
// again (source sample), when one complete sample lacked it. While the
// kernel feed streams, a process it reported ends with its exit frame; a
// sample that misses it once ends nothing, a second one in a row does (the
// feed may have lost the exit). Without the feed one miss still ends it.
func TestProcessTreeKeepsAFeedProcessOneSampleMissed(t *testing.T) {
	newTree := func(t *testing.T, hold bool) (*procTree, time.Time) {
		tree := newProcTree()
		t0 := time.Now()
		tree.merge(sampleOf("1 0 10 openshell-sandbox", "95 1 20 python3", "100 1 30 claude"), t0, t0, hold)
		if hold {
			tree.mu.Lock()
			tree.kernelExecLocked(sandboxfeed.Frame{Kind: sandboxfeed.FrameExec, ExecID: "exec-95", HostPID: 4095, PID: 95,
				Binary: "/usr/bin/python3.12"}, t0)
			tree.mu.Unlock()
		}
		return tree, t0
	}
	tree, t0 := newTree(t, true)
	t1 := t0.Add(5 * time.Second)
	// The first sample's other processes, held a sample, are recorded now.
	if started, exited := tree.merge(sampleOf("1 0 10 openshell-sandbox", "100 1 30 claude"), t1, t1, true); len(exited) != 0 || hasPID(started, 95) {
		t.Fatalf("one sample without the supervisor: started %+v exited %+v", started, exited)
	}
	t2 := t1.Add(5 * time.Second)
	if started, exited := tree.merge(sampleOf("1 0 10 openshell-sandbox", "95 1 20 python3", "100 1 30 claude"), t2, t2, true); len(exited) != 0 || hasPID(started, 95) {
		t.Fatalf("the supervisor again: started %+v exited %+v", started, exited)
	}
	t3 := t2.Add(5 * time.Second)
	if _, exited := tree.merge(sampleOf("1 0 10 openshell-sandbox", "100 1 30 claude"), t3, t3, true); len(exited) != 0 {
		t.Fatalf("a later single miss: exited %+v", exited)
	}
	t4 := t3.Add(5 * time.Second)
	if _, exited := tree.merge(sampleOf("1 0 10 openshell-sandbox", "100 1 30 claude"), t4, t4, true); len(exited) != 1 || exited[0].PID != 95 {
		t.Fatalf("two samples in a row without it: exited %+v, want the supervisor", exited)
	}

	// The feed's exit ends it at once.
	tree, t0 = newTree(t, true)
	tree.mu.Lock()
	exited := tree.kernelExitLocked(sandboxfeed.Frame{Kind: sandboxfeed.FrameExit, ExecID: "exec-95", HostPID: 4095}, t0.Add(time.Second))
	tree.mu.Unlock()
	if len(exited) != 1 || exited[0].PID != 95 {
		t.Fatalf("the feed's exit: exited %+v", exited)
	}

	// A process the feed never reported, and any process without the
	// feed, ends at the first complete sample that lacks it.
	tree, t0 = newTree(t, true)
	t1 = t0.Add(5 * time.Second)
	if _, exited := tree.merge(sampleOf("1 0 10 openshell-sandbox", "95 1 20 python3"), t1, t1, true); len(exited) != 1 || exited[0].PID != 100 {
		t.Fatalf("a sample-only process: exited %+v", exited)
	}
	tree, t0 = newTree(t, false)
	t1 = t0.Add(5 * time.Second)
	if _, exited := tree.merge(sampleOf("1 0 10 openshell-sandbox", "100 1 30 claude"), t1, t1, false); len(exited) != 1 || exited[0].PID != 95 {
		t.Fatalf("without the feed: exited %+v", exited)
	}
}

// tetragon-pr GAP-0130: the one-sample grace is for a process a complete
// sample has seen. A process only the feed reported (never sampled) whose
// exit frame was lost must not be kept: its pid can be reused by another
// process the feed does not report, which would then take over the node.
func TestProcessTreeFeedOnlyProcessGetsNoMissedGrace(t *testing.T) {
	tree := newProcTree()
	t0 := time.Now()
	tree.merge(sampleOf("1 0 10 openshell-sandbox"), t0, t0, true)
	tree.mu.Lock()
	tree.kernelExecLocked(sandboxfeed.Frame{Kind: sandboxfeed.FrameExec, ExecID: "exec-500", HostPID: 4500, PID: 500,
		Binary: "/usr/bin/sleep"}, t0)
	tree.mu.Unlock()
	t1 := t0.Add(5 * time.Second)
	_, exited := tree.merge(sampleOf("1 0 10 openshell-sandbox"), t1, t1, true)
	if len(exited) != 1 || exited[0].PID != 500 || exited[0].ExecID != "exec-500" {
		t.Fatalf("a feed-only process the first complete sample lacks: exited %+v, want the sleep", exited)
	}
	t2 := t1.Add(5 * time.Second)
	started, exited := tree.merge(sampleOf("1 0 10 openshell-sandbox", "500 1 99 python3"), t2, t2, true)
	if len(exited) != 0 {
		t.Fatalf("the reused pid: exited %+v", exited)
	}
	t3 := t2.Add(5 * time.Second)
	started2, _ := tree.merge(sampleOf("1 0 10 openshell-sandbox", "500 1 99 python3"), t3, t3, true)
	if !hasPID(started, 500) && !hasPID(started2, 500) {
		t.Fatalf("the process that reused the pid is never recorded as started")
	}
}

func hasPID(nodes []*procNode, pid int) bool {
	for _, n := range nodes {
		if n.PID == pid {
			return true
		}
	}
	return false
}
