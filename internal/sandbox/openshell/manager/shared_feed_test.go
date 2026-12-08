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

	"github.com/defenseclaw/defenseclaw/internal/sandbox/feed"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestInjectedFeedOutlivesOpenShellManager(t *testing.T) {
	e := newEnv(t, nil)
	shared := feed.New(16, nil)
	e.m = e.newManagerWithFeed(shared)
	if e.m.Feed() != shared {
		t.Fatal("manager did not use the daemon's feed")
	}
	e.run()
	_, events, cancel, ok := shared.Subscribe(shared.Seq(), "")
	if !ok {
		t.Fatal("subscribe to shared feed")
	}
	defer cancel()
	e.stop()
	shared.Publish(sandboxapi.ActivityEvent{Sandbox: "box-session", Kind: sandboxapi.ActivityLifecycle})
	select {
	case event, open := <-events:
		if !open || event.Sandbox != "box-session" {
			t.Fatalf("shared feed after OpenShell Run: event=%+v open=%v", event, open)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Box event did not reach the shared feed after OpenShell Run")
	}
	shared.Close()
	select {
	case _, open := <-events:
		if open {
			t.Fatal("daemon close left the subscriber open")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("daemon close left the subscriber waiting")
	}
	shared.Close()
}

func TestPrivateFeedClosesWithOpenShellManager(t *testing.T) {
	e := newEnv(t, nil)
	e.run()
	_, events, cancel, ok := e.m.Feed().Subscribe(e.m.Feed().Seq(), "")
	if !ok {
		t.Fatal("subscribe to private feed")
	}
	defer cancel()
	e.stop()
	select {
	case _, open := <-events:
		if open {
			t.Fatal("private feed stayed open after manager exit")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("private feed subscriber waited after manager exit")
	}
}
