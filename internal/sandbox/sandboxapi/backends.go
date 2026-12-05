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

package sandboxapi

import (
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// BackendsReport is `defenseclaw sandbox backends --json`: every sandbox
// backend this build has, probed on this computer without the daemon, the
// network or a container. testdata/backends.schema.json pins the shape;
// the TUI's Backends view reads it.
type BackendsReport struct {
	// Managed says an organization manages sandboxes on this computer: it
	// decides the backend and whether sandboxes are on.
	Managed  bool         `json:"managed"`
	Backends []BackendRow `json:"backends"`
}

// BackendRow is one backend of a BackendsReport.
type BackendRow struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Preview     bool   `json:"preview"`
	// Installed says the backend's program is on PATH (or where
	// sandbox.openshell.binary says).
	Installed bool `json:"installed"`
	// Version is the installed release ("" when it is not installed or did
	// not say).
	Version string `json:"version,omitempty"`
	// Supported is the release range DefenseClaw drives (">=0.1.6 <0.2.0").
	Supported string `json:"supported"`
	// VersionSupported says Version is in Supported.
	VersionSupported bool `json:"version_supported"`
	// PinVerified says Box's complete installed set passes its hash, private
	// path and launch checks. False does not by itself identify which failed.
	// It is absent for backends that do not use a pinned installed set.
	PinVerified *bool `json:"pin_verified,omitempty"`
	// RecoveryPending says an interrupted Box setup still needs recovery.
	// It is omitted for backends without a recoverable setup transaction.
	RecoveryPending bool `json:"recovery_pending,omitempty"`
	// Platform is "supported", or "refused" with PlatformReason saying why
	// (Windows, WSL2, an Intel Mac).
	Platform       string `json:"platform"`
	PlatformReason string `json:"platform_reason,omitempty"`
	// Driver is the compute driver the backend runs sandboxes with on this
	// operating system ("" where the platform is refused).
	Driver string `json:"driver,omitempty"`
	// Configured says sandbox.backend names it (or it is the default).
	Configured bool `json:"configured"`
	// Enabled says sandboxes are on and run with this backend; null on a
	// managed computer, where the organization decides (sandbox doctor
	// says what it decided).
	Enabled *bool `json:"enabled"`
	// Capabilities is the closed capability map of the backend table.
	Capabilities map[string]bool `json:"capabilities"`
}

// BackendName is a backend field as read: empty, from a daemon of a
// release before backends (which ran OpenShell only), is OpenShell.
func BackendName(s string) string {
	if s = strings.TrimSpace(s); s == "" {
		return sandboxbackend.OpenShell
	}
	return s
}

// BackendText is a backend for a table cell: its display name, or a
// value this build does not know made printable.
func BackendText(s string) string { return backendLabel(BackendName(s)) }

// BackendColumn says a text table of sandboxes names each one's backend:
// only with more than one backend set up.
func BackendColumn(st *Status) bool { return st != nil && len(st.Backends) > 1 }

// The platform verdicts of a BackendRow.
const (
	BackendPlatformSupported = "supported"
	BackendPlatformRefused   = "refused"
)
