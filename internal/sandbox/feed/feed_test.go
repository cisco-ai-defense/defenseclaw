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

package feed

import (
	"fmt"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// The feed is the one feed the backend router serves activity from.
var _ backend.Feed = (*Feed)(nil)

// The feed is a ring buffer read since a sequence number, for a sandbox or all.
// A subscriber gets its backlog and its sandbox's new events; a slow one gets
// a marker counting what it dropped; subscribers are capped, and a cancel
// releases the slot.
// TestFeedEndsItsStreamsWhenTheManagerStops (GAP-0092): a follower of a
// manager that stopped (its daemon let go of it, another took over) waited
// on a feed that published nothing more. The streams end, so clients
// reconnect to the feed that replaces it.
func TestFeedEndsItsStreamsWhenTheManagerStops(t *testing.T) {
	f := New(4, nil)
	_, ch, cancel, ok := f.Subscribe(0, "")
	if !ok {
		t.Fatal("no subscription")
	}
	f.Close()
	if _, open := <-ch; open {
		t.Fatal("the stream is still open")
	}
	cancel()
	f.Publish(sandboxapi.ActivityEvent{Kind: sandboxapi.ActivityLifecycle})
}

func TestFeedCloseIsTerminal(t *testing.T) {
	f := New(4, nil)
	first := f.Publish(sandboxapi.ActivityEvent{Kind: sandboxapi.ActivityLifecycle})
	f.Close()
	f.Close()
	if backlog, ch, cancel, ok := f.Subscribe(0, ""); ok || ch != nil || backlog != nil {
		cancel()
		t.Fatalf("closed feed accepted a subscriber: ok=%t backlog=%v", ok, backlog)
	}
	late := f.Publish(sandboxapi.ActivityEvent{Kind: sandboxapi.ActivityLifecycle})
	if late.Seq != 0 || f.Seq() != first.Seq {
		t.Fatalf("closed feed accepted an event: late=%+v seq=%d", late, f.Seq())
	}
	if got := f.Since(0, ""); len(got) != 1 || got[0].Seq != first.Seq {
		t.Fatalf("closed feed changed its prior backlog: %+v", got)
	}
}

func TestFeed(t *testing.T) {
	f := New(4, nil)
	for i := 1; i <= 6; i++ {
		f.Publish(sandboxapi.ActivityEvent{Kind: "k", Sandbox: fmt.Sprintf("s%d", i%2), Message: fmt.Sprint(i)})
	}
	if all := f.Since(0, ""); len(all) != 4 || all[0].Seq != 3 || all[3].Seq != 6 || f.Seq() != 6 || all[0].Time.IsZero() {
		t.Fatalf("buffer = %+v, seq %d", all, f.Seq())
	}
	if got := f.Since(4, ""); len(got) != 2 || got[0].Seq != 5 {
		t.Fatalf("since 4 = %+v", got)
	}
	if got := f.Since(0, "s1"); len(got) != 2 || got[0].Seq != 3 || got[1].Seq != 5 {
		t.Fatalf("filtered = %+v", got)
	}
	// Every event carries the feed's epoch, and a new feed (a restarted
	// daemon's) has another one.
	if all := f.Since(0, ""); len(f.Epoch()) != 16 || all[0].Epoch != f.Epoch() || all[3].Epoch != f.Epoch() || New(4, nil).Epoch() == f.Epoch() {
		t.Fatalf("epochs = %q, %+v", f.Epoch(), all)
	}

	f = New(16, nil)
	f.Publish(sandboxapi.ActivityEvent{Kind: "old", Sandbox: "a"})
	backlog, ch, cancel, ok := f.Subscribe(0, "a")
	if !ok || len(backlog) != 1 || backlog[0].Kind != "old" {
		t.Fatalf("backlog = %+v", backlog)
	}
	f.Publish(sandboxapi.ActivityEvent{Kind: "other", Sandbox: "b"})
	f.Publish(sandboxapi.ActivityEvent{Kind: "new", Sandbox: "a"})
	select {
	case ev := <-ch:
		if ev.Kind != "new" {
			t.Fatalf("event = %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("no event")
	}
	cancel()
	cancel()
	if _, open := <-ch; open {
		t.Fatal("channel open after cancel")
	}

	f = New(1024, nil)
	_, ch, cancel, _ = f.Subscribe(0, "")
	defer cancel()
	for range defaultSubscriberBuf + 10 {
		f.Publish(sandboxapi.ActivityEvent{Kind: "k"})
	}
	for range defaultSubscriberBuf {
		<-ch
	}
	f.Publish(sandboxapi.ActivityEvent{Kind: "after"})
	if marker, ev := <-ch, <-ch; marker.Kind != sandboxapi.ActivityDropped || marker.BytesUp != 10 || ev.Kind != "after" || marker.Epoch != f.Epoch() {
		t.Fatalf("marker = %+v, then %+v", marker, ev)
	}

	f = New(4, nil)
	var cancels []func()
	for i := range maxSubscribers {
		_, _, c, ok := f.Subscribe(0, "")
		if !ok {
			t.Fatalf("subscriber %d refused", i)
		}
		cancels = append(cancels, c)
	}
	if _, _, _, ok := f.Subscribe(0, ""); ok {
		t.Fatal("subscriber over the limit accepted")
	}
	cancels[0]()
	if _, _, _, ok := f.Subscribe(0, ""); !ok {
		t.Fatal("slot not released")
	}
}

// GAP-0189: after `sandbox delete NAME` and a new sandbox of that name, the
// new one's activity starts at its creation; the old one's events stay in
// the unfiltered feed, and an explicit since still reaches them.
func TestFeedOfANameStartsAtItsLatestCreation(t *testing.T) {
	f := New(16, nil)
	creating := sandboxapi.ActivityEvent{Kind: sandboxapi.ActivityLifecycle, Sandbox: "myapp", Phase: string(audit.SandboxPhaseCreating)}
	f.Publish(creating)
	f.Publish(sandboxapi.ActivityEvent{Kind: sandboxapi.ActivityLifecycle, Sandbox: "myapp", Phase: string(audit.SandboxPhaseDeleted)})
	f.Publish(sandboxapi.ActivityEvent{Kind: "other", Sandbox: "elsewhere"})
	again := f.Publish(creating)
	f.Publish(sandboxapi.ActivityEvent{Kind: sandboxapi.ActivityEgressBlocked, Sandbox: "myapp"})
	if got := f.Since(0, "myapp"); len(got) != 2 || got[0].Seq != again.Seq {
		t.Fatalf("myapp backlog = %+v; want its latest creation and after", got)
	}
	if backlog, _, cancel, _ := f.Subscribe(0, "myapp"); len(backlog) != 2 || backlog[0].Seq != again.Seq {
		cancel()
		t.Fatalf("myapp stream backlog = %+v", backlog)
	} else {
		cancel()
	}
	if got := f.Since(0, ""); len(got) != 5 {
		t.Fatalf("whole feed = %+v", got)
	}
	if got := f.Since(1, "myapp"); len(got) != 3 {
		t.Fatalf("myapp since 1 = %+v", got)
	}
}
