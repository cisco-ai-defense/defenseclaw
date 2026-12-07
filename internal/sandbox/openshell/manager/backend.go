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
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// The manager is the OpenShell backend behind the sandbox backend router.
var _ backend.Backend = (*Manager)(nil)

// Name is OpenShell's sandbox.backend value.
func (m *Manager) Name() string { return sandboxbackend.OpenShell }

// Holds says whether one of this daemon's sandboxes holds name: a record it
// loaded at construction (the kept undo snapshot of a deleted sandbox
// included), a sandbox it created or adopted since, or a create in flight,
// the names reserve refuses. It never asks the gateway, so it answers the
// same while the gateway is down.
func (m *Manager) Holds(name string) backend.Hold {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.recordsUnavailable {
		return backend.Unavailable
	}
	if b, ok := m.boxes[name]; ok && !b.collision {
		return backend.Held
	}
	if m.failedRecordNames[name] {
		return backend.Held
	}
	return backend.NotHeld
}

// RefreshHold rechecks a name only when its record failed to load or the
// records directory was unavailable. A repaired record is installed with
// its full saved state before either conservative hold is cleared.
func (m *Manager) RefreshHold(name string) backend.Hold {
	m.mu.Lock()
	need := m.recordsUnavailable || m.failedRecordNames[name]
	m.mu.Unlock()
	if need {
		m.reconcileMu.Lock()
		defer m.reconcileMu.Unlock()
		loaded := m.records.loadAllDetailed()
		for _, err := range loaded.errs {
			m.logf("%v", err)
		}
		m.installLoadedRecords(loaded)
	}
	return m.Holds(name)
}

// ApprovalPrefix is empty: OpenShell's approval ids (ap_...) carry no
// backend prefix, as before there was more than one backend.
func (m *Manager) ApprovalPrefix() string { return "" }

// CreateName is the name Create gives req, as Create derives it: the
// request's name trimmed, else a generated <repo>-<rand4> from the
// project's real path.
func (m *Manager) CreateName(req sandboxapi.CreateRequest) (string, error) {
	if name := strings.TrimSpace(req.Name); name != "" {
		return name, nil
	}
	project, err := realProject(req.Project)
	if err != nil {
		return "", err
	}
	return GenerateName(project)
}
