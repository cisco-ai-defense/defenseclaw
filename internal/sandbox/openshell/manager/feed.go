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

package manager

import "github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"

// SubscribeActivity subscribes to the activity feed (see feed.Feed.Subscribe).
func (m *Manager) SubscribeActivity(since uint64, sandbox string) ([]sandboxapi.ActivityEvent, <-chan sandboxapi.ActivityEvent, func(), bool) {
	return m.feed.Subscribe(since, sandbox)
}

// ActivitySince returns the buffered activity after since.
func (m *Manager) ActivitySince(since uint64, sandbox string) []sandboxapi.ActivityEvent {
	return m.feed.Since(since, sandbox)
}
