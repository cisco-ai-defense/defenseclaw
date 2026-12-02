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

import (
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// The manager is the OpenShell backend behind the sandbox backend router.
var _ backend.Backend = (*Manager)(nil)

// Name is OpenShell's sandbox.backend value.
func (m *Manager) Name() string { return sandboxbackend.OpenShell }

// Holds says whether one of this daemon's sandboxes holds name: a record it
// loaded at construction (the kept undo snapshot of a deleted sandbox
// included) or a create in flight, the names reserve refuses. It never asks
// the gateway, so it answers the same while the gateway is down.
func (m *Manager) Holds(name string) backend.Hold {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.boxes[name]; ok {
		return backend.Held
	}
	return backend.NotHeld
}

// ApprovalPrefix is empty: OpenShell's approval ids (ap_...) carry no
// backend prefix, as before there was more than one backend.
func (m *Manager) ApprovalPrefix() string { return "" }
